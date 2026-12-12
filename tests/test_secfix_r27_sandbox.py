"""Round 27 sandbox fix: a prefix lstat cannot check counts as a symlink before a "..".

The kernel gives up after about 40 symlink follows (ELOOP), but POSIX realpath resolves one
component at a time and caches links, so with <root>/S -> "." it resolves <root>/S/S/...(60x)
to the root and a later ".." climbs from there up to /net/<host>. A prefix past PATH_MAX is
the same: lstat fails on the text while realpath's resolved prefix stays short.
"""

import errno
import os

import pytest

from agentsec.sandbox import validators
from agentsec.sandbox.validators import path_within_roots

HOST = "attacker.example"


def test_unreadable_prefix_counts_as_a_link(monkeypatch):
    sep = os.sep
    root = sep + sep.join(["srv", "repo"])
    deep = root + sep + "S"

    def lstat(p, *a, **k):
        if p == deep:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links", p)
        if p.startswith(deep):
            raise FileNotFoundError(errno.ENOENT, "missing", p)
        return os.stat_result((0o040755, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    monkeypatch.setattr(os, "lstat", lstat)
    assert validators._dotdot_pops_a_symlink(sep.join([deep, "..", "f"]))
    # ENOENT/ENOTDIR are plain "no link": realpath takes the text as it is there too.
    assert not validators._dotdot_pops_a_symlink(sep.join([deep, "x", "..", "f"]))
    # A prefix too long to check is refused at its "..", whatever it resolves to.
    long = sep.join([root, *["d"] * 3000, "..", "f"])
    assert validators._dotdot_pops_a_symlink(long)


@pytest.mark.skipif(os.name == "nt", reason="ntpath.realpath collapses '..' before any lookup")
@pytest.mark.parametrize("n", [10, 60, 2100])
def test_self_link_loop_does_not_reach_net(tmp_path, monkeypatch, n):
    root = os.path.realpath(str(tmp_path / "repo"))
    os.mkdir(root)
    os.symlink(".", os.path.join(root, "S"))
    seen: list[str] = []
    real_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: seen.append(os.fspath(p)) or real_lstat(p))
    ups = "/".join([".."] * root.count("/"))
    value = root + "/S" * n + "/" + ups + "/net/" + HOST + "/x"
    assert path_within_roots(value, [root]) == (False, value)
    assert not any(HOST in p for p in seen)
