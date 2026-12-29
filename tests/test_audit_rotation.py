"""Audit log size limits, rotation, disk space and ``audit verify --start-seq`` (AU-4, AU-5)."""

from __future__ import annotations

import collections
import contextlib
import errno
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import yaml

from agentsec import metrics
from agentsec.cli import main
from agentsec.commands import profiles
from agentsec.gateway import ConfigError, Gateway
from agentsec.integrations.claude_code import handle
from agentsec.integrations.litellm_policy import AgentsecConfigError, PluginConfig
from agentsec.middleware import audit
from agentsec.middleware.anchor import Anchoring, WormDirAnchor, generate_signing_key
from agentsec.middleware.audit import (
    ENV_MAX_BYTES,
    ENV_MAX_TOTAL_BYTES,
    AuditLogger,
    FileSink,
    MemorySink,
    TeeSink,
    read_records,
    verify_file,
)
from agentsec.sandbox import Policy
from tests.conftest import child_pythonpath
from tests.test_gateway import FakeUpstream, call, chat, write_config
from tests.test_gateway_metrics import admin, metric

KEY, KEY2 = b"k" * 32, b"n" * 32
LIMIT = 2000  # a few records
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file semantics")


@pytest.fixture(autouse=True)
def small_limits(monkeypatch):
    monkeypatch.setattr(audit, "MIN_LIMIT_BYTES", 1)
    monkeypatch.setattr(audit, "ROTATE_RETRY_S", 0.0)
    monkeypatch.setattr(audit, "_ROOM", {})
    monkeypatch.setattr(metrics, "REGISTRY", metrics.Registry())


@pytest.fixture
def path(tmp_path):
    return tmp_path / "audit.jsonl"


def logger(path, *, key=KEY, anchoring=None, **limits):
    limits = limits or {"max_bytes": LIMIT}
    return AuditLogger(FileSink(path, **limits), chain_key=key, anchoring=anchoring)


def fill(log, n):
    for i in range(n):
        log.log("tool_request", tool="search", n=i)


def segments(path):
    return sorted(path.parent.glob(f"{path.name}.seg-*"))


def seqs(path):
    return [json.loads(line)["seq"] for line in path.read_text().splitlines()]


def disk(monkeypatch, free):
    """The audit file's disk has ``free`` bytes (a list: change it later)."""
    usage = collections.namedtuple("usage", "total used free")
    monkeypatch.setattr(audit.shutil, "disk_usage", lambda p: usage(1 << 40, 0, free[0]))


# --- rotation -------------------------------------------------------------


def test_a_full_file_is_closed_and_the_chain_goes_on(path):
    fill(logger(path), 40)
    closed = segments(path)
    assert len(closed) > 3
    for file in closed:  # named after its last record; no record is split, none over the limit
        assert file.name == f"audit.jsonl.seg-{seqs(file)[-1]:012d}"
        assert 0 < file.stat().st_size <= LIMIT
    assert [s for file in [*closed, path] for s in seqs(file)] == list(range(40))
    result = verify_file(path, keys=KEY)
    assert result.ok and result.records_checked == 40
    # One plain chain: joined, the files are what a log without rotation is.
    joined = path.with_name("joined.jsonl")
    joined.write_bytes(b"".join(f.read_bytes() for f in [*closed, path]))
    assert verify_file(joined, keys=KEY).records_checked == 40


def test_without_a_limit_there_is_one_file(path, monkeypatch):
    monkeypatch.delenv(ENV_MAX_BYTES, raising=False)
    fill(logger(path, max_bytes=None), 40)
    assert not segments(path) and verify_file(path, keys=KEY).records_checked == 40


def test_the_limits_come_from_the_environment(path, monkeypatch):
    monkeypatch.setenv(ENV_MAX_BYTES, str(LIMIT))
    monkeypatch.setenv(ENV_MAX_TOTAL_BYTES, str(3 * LIMIT))
    log = logger(path, max_bytes=None)
    with pytest.raises(OSError, match=ENV_MAX_TOTAL_BYTES):
        fill(log, 100)
    assert segments(path)


def test_an_old_log_over_the_limit_is_closed_whole(path):
    fill(logger(path, max_bytes=None), 30)
    before = path.read_bytes()
    logger(path).log("tool_request", tool="first with a limit")
    assert [f.read_bytes() for f in segments(path)] == [before]
    assert seqs(path) == [30] and verify_file(path, keys=KEY).records_checked == 31


def test_a_record_over_the_limit_is_written_whole(path):
    log = logger(path)
    log.log("x", text="a " * 1500)
    log.log("y")
    assert seqs(segments(path)[0]) == [0] and seqs(path) == [1]
    assert verify_file(path, keys=KEY).ok


def test_loggers_made_per_call_and_loggers_in_threads_share_the_rotation(path):
    for i in range(20):  # the hook and the PDP
        logger(path).log("pdp_decision", n=i)
    threads = [threading.Thread(target=fill, args=(logger(path), 25)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = verify_file(path, keys=KEY)
    assert result.ok and result.records_checked == 120 and len(segments(path)) > 5


def test_a_key_rotation_and_anchors_verify_across_segments(path, tmp_path):
    private, _ = generate_signing_key()
    anchors = tmp_path / "anchors"
    log = logger(path, anchoring=Anchoring([WormDirAnchor(anchors)], signing_key=private, every=7))
    fill(log, 15)
    log.rotate_key(KEY2)
    fill(log, 15)
    cps = [json.loads(f.read_text()) for f in anchors.rglob("*.json")]
    assert len(cps) > 3 and len(segments(path)) > 2
    assert verify_file(path, keys=[KEY, KEY2], checkpoint=cps).records_checked == 31
    # Everything after the last record of an older segment, cut: only the anchors show it.
    for file in [path, segments(path)[-1]]:
        file.unlink()
    segments(path)[-1].rename(path)
    assert verify_file(path, keys=[KEY, KEY2]).ok
    assert verify_file(path, keys=[KEY, KEY2], checkpoint=cps).status == "truncated"


def test_a_full_file_is_on_disk_before_it_is_renamed(path, monkeypatch):
    # Without AGENTSEC_AUDIT_FSYNC too: a power cut must not leave a gap between two files.
    done = []
    sync, rename = os.fsync, os.rename
    monkeypatch.setattr(audit.os, "fsync", lambda fd: done.append("fsync") or sync(fd))
    monkeypatch.setattr(audit.os, "rename", lambda a, b: done.append("rename") or rename(a, b))
    fill(logger(path), 7)
    assert done[:2] == ["fsync", "rename"]
    assert os.name != "posix" or done[2] == "fsync"  # and the folder


@posix_only
def test_the_new_file_has_the_sinks_mode(path):
    old = os.umask(0)
    try:
        log = AuditLogger(FileSink(path, mode=0o600, max_bytes=LIMIT), chain_key=KEY)
        fill(log, 20)
    finally:
        os.umask(old)
    assert {f.stat().st_mode & 0o777 for f in [path, *segments(path)]} == {0o600}


def test_a_descriptor_has_no_limits():
    sink = FileSink.__new__(FileSink)
    if os.name == "posix":
        sink.__init__("/dev/stdout", max_bytes=LIMIT, max_total_bytes=LIMIT)
        assert (sink._max_bytes, sink._max_total_bytes) == (None, None)
    from agentsec import _files

    assert not _files.is_descriptor("audit.jsonl")


# --- a crash or a failure around a rotation -------------------------------


@pytest.mark.parametrize("active", ["missing", "empty", "torn"])
def test_a_crash_after_the_rename_resumes_from_the_newest_segment(path, active):
    fill(logger(path), 20)
    last = seqs(path)[-1]
    path.rename(path.with_name(f"audit.jsonl.seg-{last:012d}"))
    if active != "missing":
        path.write_bytes(b"" if active == "empty" else b'{"action":"al')
    record = logger(path).log("tool_request", tool="after the crash")
    assert record["seq"] == last + 1  # not 0: a new chain would hide everything before it
    assert verify_file(path, keys=KEY).records_checked == last + 2


@pytest.mark.parametrize("damage", [b"", b'{"seq":4}\n', b"no newline", "last newline cut"])
def test_a_damaged_newest_segment_refuses_to_start(path, damage):
    fill(logger(path), 20)
    path.unlink()
    newest = segments(path)[-1]
    newest.write_bytes(damage if isinstance(damage, bytes) else newest.read_bytes().rstrip())
    with pytest.raises(ValueError, match="seg-0.* is not a valid record"):
        logger(path)


def test_the_downgrade_check_reads_the_oldest_segment(path):
    fill(logger(path), 10)
    first = segments(path)[0].read_bytes()
    for file in [path, *segments(path)]:
        file.unlink()
    plain = AuditLogger(FileSink(path), chain_key=None, anchoring=None)
    fill(plain, 2)
    path.with_name("audit.jsonl.seg-000000000004").write_bytes(first)
    del plain
    with pytest.raises(ValueError, match="downgrade"):
        AuditLogger(FileSink(path), chain_key=None, anchoring=None)


def test_the_downgrade_check_skips_an_empty_segment(path):
    fill(logger(path), 1)
    first = path.read_bytes()
    path.unlink()
    fill(AuditLogger(FileSink(path), chain_key=None, anchoring=None), 2)
    path.with_name("audit.jsonl.seg-000000000000").touch()
    path.with_name("audit.jsonl.seg-000000000004").write_bytes(first)
    with pytest.raises(ValueError, match="downgrade"):
        AuditLogger(FileSink(path), chain_key=None, anchoring=None)


def test_the_downgrade_check_sees_through_a_tee(path):
    fill(logger(path), 1)
    first = path.read_bytes()
    path.unlink()
    fill(AuditLogger(FileSink(path), chain_key=None, anchoring=None), 2)
    path.with_name("audit.jsonl.seg-000000000000").write_bytes(first)
    with pytest.raises(ValueError, match="downgrade"):
        AuditLogger(TeeSink(FileSink(path), MemorySink()), chain_key=None, anchoring=None)


def test_an_unkeyed_rotated_log_says_to_move_its_segments_too(path, tmp_path, caplog, monkeypatch):
    fill(AuditLogger(FileSink(path, max_bytes=LIMIT), chain_key=None, anchoring=None), 20)
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    with pytest.raises(ValueError, match=r"move it aside.*\.seg-\*"):
        logger(path)
    with caplog.at_level(logging.WARNING, "agentsec.audit"):
        AuditLogger(FileSink(path), anchoring=None)
    assert ".seg-*" in caplog.text
    old = tmp_path / "old"
    old.mkdir()
    for file in [path, *segments(path)]:
        file.rename(old / file.name)
    assert logger(path).log("x")["seq"] == 0
    assert verify_file(old / path.name).records_checked == 20


def test_a_killed_writer_leaves_a_log_that_goes_on(path):
    code = (
        "import sys\nfrom agentsec.middleware import audit\naudit.MIN_LIMIT_BYTES = 1\n"
        "log = audit.AuditLogger(audit.FileSink(sys.argv[1], max_bytes=600), "
        "chain_key=b'k' * 32, anchoring=None)\nprint('up', flush=True)\n"
        "while True: log.log('tool_request', tool='x')\n"
    )
    env = {**os.environ, "PYTHONPATH": child_pythonpath()}
    for _ in range(3):
        child = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", code, str(path)], env=env, stdout=subprocess.PIPE
        )
        assert child.stdout is not None and child.stdout.readline().strip() == b"up"
        while len(segments(path)) < 5:
            assert child.poll() is None
        child.kill()
        child.communicate()
    logger(path).log("tool_request", tool="after")
    assert verify_file(path, keys=KEY).ok


def test_no_room_for_the_new_file_refuses_and_then_goes_on(path, monkeypatch):
    log = logger(path)
    fill(log, 4)
    real, full = audit._files.open_fd, [True]

    def open_fd(*args, **kwargs):
        if full[0]:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(*args, **kwargs)

    monkeypatch.setattr(audit._files, "open_fd", open_fd)
    with pytest.raises(OSError, match="No space"):
        fill(log, 20)
    with pytest.raises(OSError, match="No space"):
        log.log("x")
    assert not path.exists()
    with pytest.raises(OSError, match="No space"):
        log.sink.check_writable()  # and does not make it with the umask's mode
    full[0] = False
    fill(log, 10)
    assert verify_file(path, keys=KEY).ok


class _FullDisk(io.FileIO):
    """Takes 40 bytes of an append, then the disk is full."""

    def write(self, data):  # type: ignore[override]
        if getattr(self, "full", False):
            raise OSError(errno.ENOSPC, "No space left on device")
        self.full = True
        return super().write(data[:40])


@pytest.mark.parametrize("limit", [LIMIT, None])
def test_a_full_disk_refuses_every_record_and_leaves_an_intact_log(path, monkeypatch, limit):
    log = logger(path, max_bytes=limit)
    fill(log, 12)
    real, full = Path.open, [True]

    def open_(self, mode="r", *args, **kwargs):
        if mode == "ab" and full[0]:
            return _FullDisk(str(self), "ab")
        return real(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_)
    for _ in range(12):
        with pytest.raises(OSError, match="No space"):
            log.log("tool_request", tool="refused")
        result = verify_file(path, keys=KEY)
        assert result.ok and result.records_checked == 12
    full[0] = False
    fill(log, 12)
    assert verify_file(path, keys=KEY).records_checked == 24


# --- a rename that is refused, or would replace something -----------------


def test_a_refused_rename_appends_up_to_twice_the_limit_then_refuses(path, monkeypatch, caplog):
    log = logger(path)
    real, refuse = os.rename, [True]

    def rename(src, dst):
        if refuse[0]:
            raise PermissionError(errno.EACCES, "in use by another process", src)
        real(src, dst)

    monkeypatch.setattr(audit.os, "rename", rename)
    with caplog.at_level(logging.WARNING, "agentsec.audit"), pytest.raises(PermissionError):
        fill(log, 100)
    size = path.stat().st_size
    assert LIMIT < size <= 2 * LIMIT and not segments(path)
    assert sum("cannot close the full audit log" in r.message for r in caplog.records) == 1
    with pytest.raises(PermissionError):
        log.log("tool_request", tool="still refused")
    assert path.stat().st_size == size and verify_file(path, keys=KEY).ok
    refuse[0] = False
    log.log("tool_request", tool="goes on")
    assert len(segments(path)) == 1 and verify_file(path, keys=KEY).ok


def test_a_refused_rename_is_not_retried_for_every_record(path, monkeypatch):
    monkeypatch.setattr(audit, "ROTATE_RETRY_S", 60.0)
    tries = []

    def rename(src, dst):
        tries.append(dst)
        raise PermissionError(errno.EACCES, "in use")

    monkeypatch.setattr(audit.os, "rename", rename)
    log = logger(path)
    while path.stat().st_size < 1.6 * LIMIT:
        log.log("tool_request", tool="x")
    assert len(tries) == 1


@pytest.mark.skipif(os.name != "nt", reason="only Windows refuses to rename an open file")
def test_a_reader_on_windows_delays_the_rotation(path):
    log = logger(path)
    log.log("x")
    with path.open("rb"), pytest.raises(PermissionError):
        fill(log, 100)
    fill(log, 10)
    assert segments(path) and verify_file(path, keys=KEY).ok


@pytest.mark.parametrize("kind", ["file", "dangling link"])
def test_a_rotation_replaces_nothing(path, tmp_path, kind):
    log = logger(path)
    fill(log, 3)
    planted, victim = [], tmp_path / "victim"
    for seq in range(3, 60):
        file = path.with_name(f"audit.jsonl.seg-{seq:012d}")
        if kind == "file":
            file.write_bytes(b"evidence")
        else:
            try:
                file.symlink_to(victim)
            except OSError:
                pytest.skip("cannot make symlinks here")
        planted.append(file)
    with pytest.raises(FileExistsError):
        fill(log, 50)
    if kind == "file":
        assert {f.read_bytes() for f in planted} == {b"evidence"}
    assert not victim.exists() and all(f.is_symlink() for f in planted) is (kind != "file")


@posix_only  # Windows never renames over a file
def test_a_segment_another_process_makes_just_before_the_rename_is_kept(path, monkeypatch):
    real, won = os.rename, []

    def rename(src, dst):
        with contextlib.suppress(FileExistsError), open(dst, "x") as fh:
            fh.write("evidence")
            won.append(Path(dst))
        real(src, dst)

    monkeypatch.setattr(audit.os, "rename", rename)
    fill(logger(path), 50)
    assert not won and verify_file(path, keys=KEY).records_checked == 50


def test_a_linked_log_rotates_the_file_and_keeps_the_link(path, tmp_path):
    volume = tmp_path / "volume"
    volume.mkdir()
    (volume / "real.jsonl").touch()
    try:
        path.symlink_to(volume / "real.jsonl")
    except OSError:
        pytest.skip("cannot make symlinks here")
    fill(logger(path), 20)
    assert path.is_symlink() and not segments(path)
    assert segments(volume / "real.jsonl")
    for name in (path, volume / "real.jsonl"):
        assert verify_file(name, keys=KEY).records_checked == 20


def test_a_link_planted_where_the_new_file_goes_is_not_followed(path, tmp_path, monkeypatch):
    victim = tmp_path / "victim"
    real = os.rename

    def rename(src, dst):  # the attacker wins the moment between the rename and the new file
        real(src, dst)
        os.symlink(victim, src)

    try:
        os.symlink(victim, tmp_path / "probe")
    except OSError:
        pytest.skip("cannot make symlinks here")
    monkeypatch.setattr(audit.os, "rename", rename)
    log = logger(path)
    for _ in range(3):
        with pytest.raises(OSError):
            fill(log, 20)
    assert not victim.exists()


def test_the_new_file_is_opened_without_following_a_link(path, monkeypatch):
    # As above, where links cannot be made.
    real, seen = audit._files.open_fd, []

    def open_fd(*args, **kwargs):
        seen.append(kwargs.get("nofollow"))
        return real(*args, **kwargs)

    monkeypatch.setattr(audit._files, "open_fd", open_fd)
    fill(logger(path), 20)
    assert seen and all(seen)


# --- total limit, free space and the early warning ------------------------


def test_the_total_limit_refuses_and_deletes_nothing(path):
    cap = 5 * LIMIT
    log = logger(path, max_bytes=LIMIT, max_total_bytes=cap)
    with pytest.raises(OSError, match="total limit") as e:
        fill(log, 200)
    assert e.value.errno == errno.ENOSPC
    files = {f: f.read_bytes() for f in [path, *segments(path)]}
    used = sum(map(len, files.values()))
    assert cap - LIMIT < used <= cap
    for _ in range(3):
        with pytest.raises(OSError, match="total limit"):
            log.log("tool_request", tool="refused", n=1)
    with pytest.raises(OSError, match="total limit"):
        log.sink.check_writable()  # /readyz, before the caller of the next request finds out
    assert {f: f.read_bytes() for f in [path, *segments(path)]} == files
    result = verify_file(path, keys=KEY)
    assert result.ok
    # Room again once an operator archives a segment, without a restart.
    segments(path)[0].rename(path.with_name("archived"))
    log.log("tool_request", tool="goes on")
    log.sink.check_writable()
    path.with_name("archived").rename(path.with_name("audit.jsonl.seg-000000000001"))
    assert verify_file(path, keys=KEY).records_checked == result.records_checked + 1


def test_a_total_limit_alone_caps_the_one_file(path):
    log = logger(path, max_total_bytes=LIMIT)
    with pytest.raises(OSError, match="total limit"):
        fill(log, 100)
    assert path.stat().st_size <= LIMIT and not segments(path) and verify_file(path, keys=KEY).ok


def test_a_new_process_counts_the_segments_already_there(path):
    fill(logger(path, max_bytes=LIMIT), 60)
    log = logger(path, max_bytes=LIMIT, max_total_bytes=3 * LIMIT)
    with pytest.raises(OSError, match="total limit"):
        log.log("x")


def test_the_total_limit_refuses_while_the_segments_cannot_be_counted(path, monkeypatch):
    fill(logger(path, max_bytes=LIMIT), 60)
    monkeypatch.setattr(audit, "_ROOM", {})  # a new process
    log = logger(path, max_bytes=LIMIT, max_total_bytes=3 * LIMIT)
    size, real = path.stat().st_size, os.listdir

    def listdir(folder):
        raise PermissionError(errno.EACCES, "Permission denied", folder)

    monkeypatch.setattr(audit.os, "listdir", listdir)
    for _ in range(4):  # each one, not only the first
        with pytest.raises(PermissionError):
            log.log("x")
    with pytest.raises(PermissionError):
        log.sink.check_writable()
    assert path.stat().st_size == size
    monkeypatch.setattr(audit.os, "listdir", real)
    with pytest.raises(OSError, match="total limit"):
        log.log("x")


def test_one_oversize_record_does_not_take_a_replica_out(path):
    log = logger(path, max_total_bytes=100_000)
    with pytest.raises(OSError, match="total limit"):
        log.log("x", items=["a " * 1500] * 40)
    log.sink.check_writable()  # there is room for every normal record
    log.log("x")


def test_the_probe_fails_before_the_total_limit_is_reached(path):
    log = logger(path, max_total_bytes=10_000)
    log.log("x")
    while path.stat().st_size <= 9_000:
        log.sink.check_writable()
        log.log("x")
    with pytest.raises(OSError, match="total limit"):
        log.sink.check_writable()
    log.log("written from the reserve")
    assert audit.MIN_ROOM_BYTES == 1 << 16


def test_the_probe_fails_while_the_reserve_is_short_and_writes_go_on(path, monkeypatch):
    free = [audit.MIN_FREE_BYTES]
    disk(monkeypatch, free)
    log = logger(path, max_bytes=None)
    log.sink.check_writable()
    free[0] -= 1
    with pytest.raises(OSError, match="reserve") as e:
        log.sink.check_writable()
    assert e.value.errno == errno.ENOSPC
    log.log("tool_request", tool="written from the reserve")
    free[0] += 1
    log.sink.check_writable()
    assert audit.MIN_FREE_BYTES == 16 << 20


def test_low_free_space_warns_once_before_anything_is_refused(path, monkeypatch, caplog):
    free = [audit.LOW_FREE_BYTES]
    disk(monkeypatch, free)
    monkeypatch.setattr(audit, "SPACE_CHECK_S", 0.0)

    def low():
        return metric(metrics.REGISTRY.render(), "agentsec_audit_storage_low")

    def warned():
        return sum("running out of room" in r.message for r in caplog.records)

    with caplog.at_level(logging.WARNING, "agentsec.audit"):
        logger(path, max_bytes=None).log("x")
        assert (low(), warned()) == (0, 0)
        free[0] -= 1
        for _ in range(5):  # a logger per call, as the PDP makes
            logger(path, max_bytes=None).log("x")
        assert (low(), warned()) == (1, 1)
        logger(path, max_bytes=None).sink.check_writable()  # still accepted
        free[0] += 1
        logger(path, max_bytes=None).log("x")
        assert low() == 0
        free[0] = 0
        logger(path, max_bytes=None).log("x")
        assert (low(), warned()) == (1, 2)


def test_the_total_limit_warns_before_it_refuses(path, caplog):
    cap = 10 * LIMIT
    log = logger(path, max_bytes=LIMIT, max_total_bytes=cap)
    warned_at = None
    with caplog.at_level(logging.WARNING, "agentsec.audit"):
        with pytest.raises(OSError, match="total limit"):
            for _ in range(1000):
                log.log("tool_request", tool="x")
                if warned_at is None and caplog.records:
                    warned_at = sum(f.stat().st_size for f in [path, *segments(path)])
    assert warned_at is not None and 0.8 * cap <= warned_at < 0.85 * cap
    assert len(caplog.records) == 1 and "running out of room" in caplog.text


def test_writes_do_not_look_at_the_disk_each_time(path, monkeypatch):
    looks = []
    real_list, real_usage = os.listdir, shutil.disk_usage
    monkeypatch.setattr(audit.os, "listdir", lambda p: looks.append(p) or real_list(p))
    monkeypatch.setattr(audit.shutil, "disk_usage", lambda p: looks.append(p) or real_usage(p))
    log = logger(path, max_bytes=1 << 20, max_total_bytes=1 << 30)
    log.log("x")
    looks.clear()
    fill(log, 200)
    assert len(looks) <= 2  # one look at most, should SPACE_CHECK_S pass meanwhile


def test_much_written_since_the_last_look_forces_one(path, monkeypatch):
    free = [1 << 40]
    disk(monkeypatch, free)
    monkeypatch.setattr(audit, "MIN_FREE_BYTES", 3000)
    log = logger(path, max_bytes=None)
    log.log("x")
    free[0] = 0  # a flood fills the disk within SPACE_CHECK_S
    fill(log, 20)
    assert metric(metrics.REGISTRY.render(), "agentsec_audit_storage_low") == 1


# --- settings -------------------------------------------------------------

BAD = ["0", "-1", "1.5", "256MB", "\uff12\uff10\uff10\uff10", "9" * 30, "true", "65535"]


@pytest.mark.parametrize("env", [ENV_MAX_BYTES, ENV_MAX_TOTAL_BYTES])
@pytest.mark.parametrize("value", BAD)
def test_a_bad_limit_stops_the_start_everywhere(tmp_path, monkeypatch, capsys, env, value):
    monkeypatch.setattr(audit, "MIN_LIMIT_BYTES", 1 << 16)
    monkeypatch.setenv(env, value)
    path = tmp_path / "a.jsonl"
    with pytest.raises(ValueError, match=env):
        FileSink(path)
    config = write_config(tmp_path)
    with pytest.raises(ConfigError, match=env):
        Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    (tmp_path / "policy.yaml").write_text("version: 2\ntools: {}\n")
    params = {
        "agentsec_policy": str(tmp_path / "policy.yaml"),
        "agentsec_audit_log": str(path),
        "agentsec_single_worker": True,
    }
    with pytest.raises(AgentsecConfigError, match=env):
        PluginConfig.from_params(params)
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "tool_name": "Read",
        "tool_input": {"file_path": "a"},
    }
    with pytest.raises(ValueError, match=env):  # cmd_hook answers any exception with a block
        handle(event, Policy.from_dict({"tools": {}}), tmp_path / "state", audit=path)
    capsys.readouterr()
    (tmp_path / "tokens").write_text("ci " + "t" * 40 + "\n")
    pdp = ["pdp", "serve", "--policy", str(tmp_path / "policy.yaml"), "--audit", str(path)]
    pdp += ["--state-dir", str(tmp_path / "pdp"), "--tokens-file", str(tmp_path / "tokens")]
    assert main(pdp) == 2
    assert env in capsys.readouterr().err
    assert not path.exists()


@pytest.mark.parametrize("key", ["max_bytes", "max_total_bytes"])
@pytest.mark.parametrize("value", ["0", "-5", "1.5", "true", "256MB", "1000"])
def test_a_bad_gateway_limit_stops_serve_and_its_check(tmp_path, monkeypatch, capsys, key, value):
    from tests.test_gateway import HDR_OK

    monkeypatch.setattr(audit, "MIN_LIMIT_BYTES", 1 << 16)
    monkeypatch.setenv("AGENTSEC_TEST_HDR_OK", HDR_OK)
    extra = (
        "identity: {mode: header, header_secret: env:AGENTSEC_TEST_HDR_OK}\n"
        f"audit: {{file: audit.jsonl, {key}: %s}}\n"
    )
    write_config(tmp_path, extra=extra % (1 << 20))
    serve = ["serve", "--config", str(tmp_path / "gateway.yaml"), "--check"]
    assert main(serve) == 0
    file = tmp_path / "gateway.yaml"
    file.write_text(file.read_text().replace(str(1 << 20), value))
    capsys.readouterr()
    assert main(serve) == 2
    assert key in capsys.readouterr().err


def test_the_gateway_rotates_reports_and_fails_closed(tmp_path, monkeypatch):
    free = [1 << 40]
    disk(monkeypatch, free)
    config = write_config(
        tmp_path, extra="audit: {file: audit.jsonl, max_bytes: 3000, max_total_bytes: 12000}\n"
    )
    app = Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)

    def low():
        return metric(admin(app, "/metrics")[1], "agentsec_gateway_audit_storage_low")

    assert call(app, body=chat())[0] == 200
    assert low() == 0 and admin(app, "/readyz")[0] == 200
    free[0] = audit.LOW_FREE_BYTES - 1
    assert low() == 1 and admin(app, "/readyz")[0] == 200  # a warning, not a refusal
    free[0] = audit.MIN_FREE_BYTES - 1
    status, body = admin(app, "/readyz")
    assert status == 503 and "audit_unwritable" in body
    free[0] = 1 << 40
    assert low() == 0
    codes = [call(app, body=chat())[0] for _ in range(40)]
    assert codes[0] == 200 and codes[-1] == 503 and set(codes) == {200, 503}
    assert low() == 1 and admin(app, "/readyz")[0] == 503
    path = tmp_path / "audit.jsonl"
    assert segments(path) and verify_file(path).ok
    if os.name == "posix":
        assert {f.stat().st_mode & 0o777 for f in [path, *segments(path)]} == {0o600}


def test_litellm_does_not_start_without_the_reserve(tmp_path, monkeypatch):
    disk(monkeypatch, [audit.MIN_FREE_BYTES - 1])
    (tmp_path / "policy.yaml").write_text("version: 2\ntools: {}\n")
    params = {
        "agentsec_policy": str(tmp_path / "policy.yaml"),
        "agentsec_audit_log": str(tmp_path / "a.jsonl"),
        "agentsec_single_worker": True,
    }
    with pytest.raises(AgentsecConfigError, match="reserve"):
        PluginConfig.from_params(params)


# --- what a verifier sees -------------------------------------------------


def _swap(path):
    a, b = segments(path)[1:3]
    one, two = a.read_bytes(), b.read_bytes()
    a.write_bytes(two)
    b.write_bytes(one)


def _edit(path):
    file = segments(path)[1]
    file.write_bytes(file.read_bytes().replace(b'"search"', b'"seorch"', 1))


def _hard_link(path, i):
    path.unlink()
    os.link(segments(path)[i], path)


def _planted(path):
    path.with_name("audit.jsonl.seg-0000000000000").write_bytes(segments(path)[0].read_bytes())


@pytest.mark.parametrize(
    "tamper, reason",
    [
        (lambda p: segments(p)[2].unlink(), "sequence gap"),
        (lambda p: segments(p)[-1].unlink(), "sequence gap"),
        (lambda p: segments(p)[0].unlink(), "an earlier segment is missing"),
        (_swap, "sequence gap"),
        (_edit, "contents do not match"),
        (_planted, "sequence gap"),
        (lambda p: _hard_link(p, 2), "sequence gap"),
        (lambda p: _hard_link(p, -1), "sequence gap"),
        (lambda p: segments(p)[1].write_bytes(b""), "sequence gap"),
        (lambda p: segments(p)[1].write_bytes(b"{x\n"), r"seg-\d+ line 1 is not valid JSON"),
        (lambda p: path_replace_dir(segments(p)[1]), "sequence gap"),
    ],
)
def test_tampering_with_segments_is_reported(path, capsys, monkeypatch, tamper, reason):
    fill(logger(path), 40)
    monkeypatch.setenv("CHAIN", KEY.hex())
    verify = ["audit", "verify", str(path), "--key", "env:CHAIN"]
    assert main(verify) == 0
    assert "40 record(s)" in capsys.readouterr().out
    tamper(path)
    for command in (verify, ["audit", "summary", *verify[2:]], ["audit-export", *verify[2:]]):
        assert main(command) == 1
        assert re.search(reason, capsys.readouterr().err)


def path_replace_dir(file):
    file.unlink()
    file.mkdir()


@posix_only
def test_a_fifo_named_like_a_segment_does_not_hang_the_verifier(path):
    fill(logger(path), 20)
    os.mkfifo(path.with_name("audit.jsonl.seg-000000000000"))
    assert verify_file(path, keys=KEY).records_checked == 20


def test_a_missing_active_file_is_an_error(path, capsys, monkeypatch):
    monkeypatch.setenv("CHAIN", KEY.hex())
    fill(logger(path), 20)
    path.unlink()
    assert main(["audit", "verify", str(path), "--key", "env:CHAIN"]) == 2


def test_other_files_beside_the_log_are_not_read(path):
    fill(logger(path), 20)
    for name in (
        "audit.jsonl.seg-12",
        "audit.jsonl.seg-000000000003.gz",
        "xaudit.jsonl.seg-000000000003",
        "auditXjsonl.seg-000000000003",
        "audit.jsonl.torn-000000000003",
    ):
        path.with_name(name).write_text("not a record")
    assert verify_file(path, keys=KEY).records_checked == 20


@posix_only
@pytest.mark.parametrize("rotations", [1, 3])
def test_a_rotation_while_a_verifier_starts_is_not_tampering(path, monkeypatch, rotations):
    log = logger(path)
    fill(log, 20)
    want = 20
    real = audit._segments

    def segments_after_rotations(p):
        monkeypatch.setattr(audit, "_segments", real)
        before = len(segments(path))
        while len(segments(path)) < before + rotations:
            log.log("tool_request", tool="meanwhile")
        return real(p)

    monkeypatch.setattr(audit, "_segments", segments_after_rotations)
    result = verify_file(path, keys=KEY)
    assert result.ok and result.records_checked >= want


# What a verifier can see of a rotation, by when it looks. The file it opened as the active one
# is closed as segment 2 meanwhile. Opening that by its new name gives the same open file, so
# these run on Windows too, which would not rename it while it is open.
#   listed: how its first list shows segment 2 (as the empty name _rotate took, not at all, or
#   as it is) and up to which segment it goes; at_path: what its first look at the path finds.
VIEWS = {
    "name taken, renamed after the list": ("empty", 2, "it"),
    "name taken, renamed and rotated again during the list": ("empty", 4, "newer"),
    "name taken, the next file not made yet": ("empty", 2, "nothing"),
    "missed by the list, which has newer ones": ("missed", 4, "newer"),
    "missed by the list, renamed after it": ("missed", 1, "it"),
    "renamed, the next file not made yet": ("closed", 2, "nothing"),
    "renamed and rotated again before the list": ("closed", 4, "newer"),
    "both names lead to it for a moment": ("closed", 2, "it"),
}


@pytest.mark.parametrize("removed", [False, True])
@pytest.mark.parametrize("view", VIEWS)
def test_a_rotation_at_any_moment_of_a_verify_is_not_tampering(path, monkeypatch, view, removed):
    how, last, at_path = VIEWS[view]
    fill(logger(path), 40)
    files = segments(path)
    assert len(files) > 5
    end = seqs(files[2])[-1]
    if removed:
        files[1].unlink()  # what is really missing is still reported
    empty = path.with_name("empty")
    empty.touch()
    real_list, real_stat, lists, looks = audit._segments, os.stat, [], []

    def first_list(p):
        lists.append(p)
        if len(lists) > 1:
            return real_list(p)
        found = [(f, info) for f, info in real_list(p) if f.name <= files[last].name]
        if how == "missed":
            return [(f, info) for f, info in found if f.name != files[2].name]
        if how == "empty":
            return [(f, empty.stat() if f.name == files[2].name else i) for f, i in found]
        return found

    def first_stat(p, *args, **kwargs):
        if p == path and lists and not looks:
            looks.append(p)
            if at_path == "nothing":
                raise FileNotFoundError(errno.ENOENT, "No such file", str(p))
            return real_stat(files[2] if at_path == "it" else p)
        return real_stat(p, *args, **kwargs)

    monkeypatch.setattr(
        audit, "_open_active", lambda p: files[2].open(encoding="utf-8", newline="")
    )
    monkeypatch.setattr(audit, "_segments", first_list)
    monkeypatch.setattr(audit.os, "stat", first_stat)
    result = verify_file(path, keys=KEY)
    if removed:
        assert not result.ok and "sequence gap" in result.reason
    else:
        assert result.ok and result.records_checked == end + 1, result.reason
    assert looks and len(lists) <= 2


@posix_only  # the same, with a real rename: Windows refuses it while a verifier has the file open
def test_a_verify_started_just_before_the_rename_reads_nothing_twice(path, monkeypatch):
    log = logger(path)
    fill(log, 20)
    real, readers = os.rename, []

    def rename(src, dst):
        assert os.path.getsize(dst) == 0
        bad = []
        reader = read_records(path, bad)
        readers.append((next(reader)["seq"], reader, bad))  # open, and its list is taken
        real(src, dst)

    monkeypatch.setattr(audit.os, "rename", rename)
    fill(log, 20)
    assert len(readers) > 1
    for first, reader, bad in readers:
        read = [first, *(r["seq"] for r in reader)]
        assert not bad and read == list(range(len(read)))


def test_a_name_taken_for_a_rename_that_was_then_refused_is_not_opened(path, monkeypatch):
    fill(logger(path), 20)
    real, gone = audit._segments, path.with_name("audit.jsonl.seg-000000000099")
    gone.touch()
    taken = (gone, gone.stat())
    gone.unlink()
    monkeypatch.setattr(audit, "_segments", lambda p: [*real(p), taken])
    assert verify_file(path, keys=KEY).records_checked == 20


@pytest.mark.parametrize("then", ["finished", "finished and one more", "undone", "left"])
def test_a_record_read_while_it_is_written_is_not_tampering(path, monkeypatch, then):
    fill(logger(path), 20)
    whole = path.read_bytes()
    lines = whole.splitlines(keepends=True)
    more = lines[-2:] if then == "finished and one more" else lines[-1:]
    kept = whole[: -sum(map(len, more))]
    path.write_bytes(kept + more[0][:50])
    waits = []

    def sleep(s):
        waits.append(s)
        if len(waits) == 2 and then != "left":
            path.write_bytes(kept if then == "undone" else whole)

    monkeypatch.setattr(audit.time, "sleep", sleep)
    result = verify_file(path, keys=KEY)
    if then == "left":  # a crash, or someone cut it
        assert not result.ok and "is not valid JSON" in result.reason
        assert sum(waits) <= 0.05
    else:
        # What came after the unfinished record is left for the next verify.
        want = 20 if then == "finished" else 19
        assert result.ok and result.records_checked == want


def test_a_writer_cannot_hold_off_the_verdict_with_unfinished_lines(path, monkeypatch):
    log = logger(path)
    fill(log, 20)
    checkpoint = log.checkpoint()
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:-1]) + b" ")  # the last record is cut off
    waits = []

    def sleep(s):
        waits.append(s)
        assert len(waits) <= 5, "still waiting"
        with path.open("ab") as f:
            f.write(b"\n ")

    monkeypatch.setattr(audit.time, "sleep", sleep)
    result = verify_file(path, checkpoint=checkpoint, keys=KEY)
    assert waits and result.status == "truncated"


def test_a_verify_with_no_rotation_going_on_does_not_wait(path, monkeypatch):
    fill(logger(path), 20)
    monkeypatch.setattr(audit.time, "sleep", lambda s: pytest.fail("waited"))
    assert verify_file(path, keys=KEY).ok


def test_verifying_a_log_that_is_being_written_and_rotated(path):
    log = logger(path)
    log.log("first")
    stop, failed = threading.Event(), []

    def write():
        while not stop.is_set():
            try:
                log.log("tool_request", tool="x")
            except PermissionError as e:  # Windows, a verifier had the file open for too long
                if os.name != "nt":
                    failed.append(e)

    writer = threading.Thread(target=write)
    writer.start()
    try:
        results = [verify_file(path, keys=KEY) for _ in range(25)]
    finally:
        stop.set()
        writer.join()
    assert not failed and all(r.ok for r in results), [r for r in results if not r.ok]
    fill(log, 10)  # with no reader left: on Windows they can hold off every rotation before
    assert verify_file(path, keys=KEY).ok and segments(path)


def test_the_moment_without_an_active_file_is_waited_out(path, monkeypatch):
    fill(logger(path), 20)
    aside, waits = path.rename(path.with_name("aside")), []

    def sleep(s):  # at the second try the logger is rotating again
        waits.append(s)
        if len(waits) == 2:
            aside.rename(path)

    monkeypatch.setattr(audit.time, "sleep", sleep)
    assert verify_file(path, keys=KEY).records_checked == 20
    assert sum(waits) <= 0.05


def test_a_logger_is_not_made_while_another_rotates_the_file(path, monkeypatch):
    log = logger(path)
    fill(log, 3)
    real, made = os.rename, []

    def rename(src, dst):
        real(src, dst)
        other = threading.Thread(target=lambda: made.append(logger(path)))
        other.start()
        other.join(0.2)
        assert not made and not path.exists()  # it waits; the new file is made with our mode
        threads.append(other)

    threads: list[threading.Thread] = []
    monkeypatch.setattr(audit.os, "rename", rename)
    fill(log, 4)
    monkeypatch.setattr(audit.os, "rename", real)
    assert threads
    for t in threads:
        t.join()
    made[0].log("x")
    assert verify_file(path, keys=KEY).ok


def test_policy_learn_reads_each_file_of_a_rotated_log_once(path, capsys):
    policy = Policy.from_dict({"tools": {f"tool_{i}": {"args": {}} for i in range(12)}})
    from agentsec.sandbox.guard import ToolGuard
    from agentsec.types import ToolCall

    guard = ToolGuard(policy, audit=logger(path))
    for i in range(12):
        assert guard.authorize(ToolCall(f"tool_{i}", {})).allowed
    closed = segments(path)
    assert closed
    for logs in (
        [str(path)],
        [str(path), *map(str, closed)],
    ):  # and as the shell expands audit.jsonl*
        assert main(["policy-learn", *logs]) == 0
        learned = yaml.safe_load(capsys.readouterr().out)["tools"]
        assert set(learned) == {f"tool_{i}" for i in range(12)}
        assert len(list(profiles._records(logs))) == sum(len(seqs(f)) for f in [path, *closed])


# --- audit verify --start-seq ---------------------------------------------


@pytest.fixture
def archived(path, tmp_path, monkeypatch):
    """A rotated, anchored log; ``archived(n)`` moves its first ``n`` segments away and returns
    the seq it now begins at."""
    private, public = generate_signing_key()
    anchors = tmp_path / "anchors"
    log = logger(path, anchoring=Anchoring([WormDirAnchor(anchors)], signing_key=private, every=1))
    fill(log, 40)
    monkeypatch.setenv("CHAIN", KEY.hex())
    (tmp_path / "pub.pem").write_bytes(public)

    def archive(n):
        files = segments(path)
        for file in files[:n]:
            file.unlink()
        return seqs(files[n])[0]

    archive.log = log
    archive.anchor = lambda seq: next(anchors.rglob(f"{seq:012d}.json"))
    archive.anchors = anchors
    return archive


def start(path, seq, checkpoint, *extra, pubkey=True):
    args = ["audit", "verify", str(path), "--key", "env:CHAIN", "--start-seq", str(seq)]
    if checkpoint is not None:
        args += ["--checkpoint", str(checkpoint)]
    if pubkey:
        args += ["--pubkey", str(path.parent / "pub.pem")]
    return main([*args, *extra])


def test_start_seq_verifies_what_is_left_and_says_what_is_not(path, archived, capsys):
    n = archived(3)
    for checkpoint in (archived.anchor(n), archived.anchor(39), archived.anchor(39).parent):
        assert start(path, n, checkpoint) == 0
        out = capsys.readouterr().out
        assert f"OK: {40 - n} record(s)" in out and f"records 0 to {n - 1}" in out
        assert "NOT CHECKED" in out
    # Without it the log fails, and the message names the reason.
    assert main(["audit", "verify", str(path), "--key", "env:CHAIN"]) == 1
    assert f"begins at seq {n}: an earlier segment is missing" in capsys.readouterr().err


def test_start_seq_counts_the_unanchored_tail(path, archived, capsys):
    n = archived(2)
    assert start(path, n, archived.anchor(35)) == 0
    assert "4 record(s) after it are not anchored (1 anchor(s) checked)" in capsys.readouterr().out


def test_start_seq_must_match_the_first_record(path, archived, capsys):
    n = archived(3)
    for wrong in (n - 1, n + 1, 0):
        assert start(path, wrong, archived.anchor(39)) == 1
        assert "does not begin at the start seq" in capsys.readouterr().err


def test_start_seq_needs_a_signed_checkpoint_at_or_after_it(path, archived, capsys, tmp_path):
    n = archived(3)
    assert start(path, n, None, pubkey=False) == 2
    assert start(path, n, archived.anchor(39), pubkey=False) == 2
    assert "--start-seq needs --pubkey" in capsys.readouterr().err
    assert start(path, n, archived.anchor(n - 1)) == 2
    assert "no checkpoint at or after the start seq" in capsys.readouterr().err
    unsigned = {k: v for k, v in json.loads(archived.anchor(39).read_text()).items() if k != "sig"}
    (tmp_path / "unsigned.json").write_text(json.dumps(unsigned))
    assert start(path, n, tmp_path / "unsigned.json") == 1
    for bad in ("-1", "x"):
        with pytest.raises(SystemExit) as e:
            start(path, bad, archived.anchor(39))
        assert e.value.code == 2


def test_start_seq_refuses_a_log_rebuilt_from_there(path, archived, capsys):
    # Someone with the chain key drops a record and rebuilds the rest; the anchors are signed.
    n = archived(3)
    records = [r for r in _all(path) if r["seq"] != n + 1]
    prev = records[0]["prev_hash"]
    for i, rec in enumerate(records):
        rec.pop("hash")
        rec.update(seq=n + i, prev_hash=prev)
        rec["hash"] = prev = audit.compute_hash(rec, KEY)
    for file in segments(path):
        file.unlink()
    path.write_text("".join(audit._line(r) + "\n" for r in records))
    assert start(path, n, archived.anchor(30)) == 1
    assert "does not match the checkpoint" in capsys.readouterr().err


def _all(path):
    return list(read_records(path, []))


def test_start_seq_uses_the_checkpoint_just_before_it(path, archived):
    n = archived(3)
    before = json.loads(archived.anchor(n - 1).read_text())
    after = json.loads(archived.anchor(39).read_text())
    assert verify_file(path, checkpoint=[before, after], keys=KEY, start_seq=n).ok
    before["hash"] = "0" * 64
    result = verify_file(path, checkpoint=[before, after], keys=KEY, start_seq=n)
    assert not result.ok and result.first_bad_seq == n


@pytest.mark.parametrize("old_key", [True, False])
def test_start_seq_at_a_key_rotation_record(path, archived, old_key):
    last = archived.log.rotate_key(KEY2)["seq"]
    fill(archived.log, 1)
    records = [r for r in _all(path) if r["seq"] >= last]
    for file in segments(path):
        file.unlink()
    path.write_text("".join(audit._line(r) + "\n" for r in records))
    cp = {"seq": records[-1]["seq"], "hash": records[-1]["hash"]}
    keys = [KEY, KEY2] if old_key else [KEY2]
    result = verify_file(path, checkpoint=cp, keys=keys, start_seq=last)
    assert result.ok is old_key  # its signature is by the old key


def test_start_seq_zero_is_the_whole_log(path, archived, capsys):
    assert start(path, 0, archived.anchor(39)) == 0
    out = capsys.readouterr().out
    assert "40 record(s)" in out and "NOT CHECKED" not in out


def test_summary_and_export_read_a_log_whose_start_was_archived(path, archived, capsys):
    n = archived(3)
    args = [str(path), "--key", "env:CHAIN"]
    signed = ["--checkpoint", str(archived.anchor(39)), "--pubkey", str(path.parent / "pub.pem")]
    note = f"NOT CHECKED: records 0 to {n - 1}"
    for command in (["audit", "summary"], ["audit-export"]):
        assert main([*command, *args]) == 1
        capsys.readouterr()
        # The same conditions as `audit verify`.
        assert main([*command, *args, "--start-seq", str(n)]) == 2
        assert main([*command, *args, *signed, "--start-seq", str(n + 1)]) == 1
        assert capsys.readouterr().out == ""
    assert main(["audit", "summary", *args, *signed, "--start-seq", str(n), "--json"]) == 0
    out, err = capsys.readouterr()
    summary = json.loads(out)
    assert summary["records"] == 40 - n and summary["start_seq"] == n and note in err
    assert main(["audit-export", *args, *signed, "--start-seq", str(n)]) == 0
    out, err = capsys.readouterr()
    assert len(out.splitlines()) == 40 - n and note in err
    with pytest.raises(SystemExit):
        main(["audit-export", *args, *signed, "--start-seq", "-1"])
    # It is a verify option: --no-verify would ignore it.
    assert main(["audit", "summary", *args, "--no-verify", "--start-seq", str(n)]) == 2


def test_another_sink_makes_the_new_file_as_the_one_that_rotated_would(path, monkeypatch):
    first, second = logger(path), logger(path)
    fill(first, 4)
    real, fail, made = audit._files.open_fd, [True], []

    def open_fd(name, mode, **kwargs):
        if fail[0]:
            raise OSError(errno.EMFILE, "Too many open files")
        made.append((mode, kwargs.get("nofollow"), os.path.exists(name)))
        return real(name, mode, **kwargs)

    monkeypatch.setattr(audit._files, "open_fd", open_fd)
    with pytest.raises(OSError, match="Too many"):
        fill(first, 20)
    assert not path.exists()
    fail[0] = False
    second.log("x")  # with a plain open, the file got the umask's mode
    assert made == [(second.sink._mode, True, False)]
    fill(first, 5)
    assert verify_file(path, keys=KEY).ok


def test_git_ignores_every_file_of_a_log():
    git, root = shutil.which("git"), Path(__file__).parent.parent
    if git is None or not (root / ".git").exists():
        pytest.skip("not a git checkout")
    names = [
        "audit.jsonl",
        "audit.jsonl.seg-000000000004",
        "audit.jsonl.torn-20261226T000000000000Z",
        "audit-1.jsonl.seg-000000000004",
    ]
    out = subprocess.run(  # noqa: S603
        [git, "-C", str(root), "check-ignore", *names], capture_output=True, text=True, check=False
    )
    assert out.stdout.split() == names
