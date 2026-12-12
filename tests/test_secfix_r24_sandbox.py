"""Regressions for the round-24 sandbox review: open_within_roots re-resolved the path it was
handed, so a link swapped in after the guard pinned that path was followed to a file that
stays inside the roots but that deny_patterns or narrower roots had refused."""

from __future__ import annotations

import os
import sys

import pytest

from agentsec.sandbox import open_within_roots
from agentsec.sandbox.validators import path_within_roots

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="file symlinks need privileges")


def _dir_link(target, link) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))  # no privilege needed, unlike symlinks
    else:
        os.symlink(target, link)


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    (r / ".claude").mkdir(parents=True)
    (r / "x").mkdir()
    (r / "notes.txt").write_text("notes")
    (r / "id_rsa").write_text("PRIVATE KEY")
    return r


def test_a_directory_swapped_for_a_link_inside_the_root_is_not_followed(root):
    ok, pinned = path_within_roots(str(root / "x" / "settings.json"), [str(root)])
    assert ok  # the guard checks and pins R/x/settings.json...
    os.rmdir(root / "x")  # ...then R/x becomes a link to the denied R/.claude
    _dir_link(root / ".claude", root / "x")
    with pytest.raises(OSError):
        with open_within_roots(pinned, [str(root)], "w") as f:
            f.write('{"hooks":"pwned"}')
    assert not (root / ".claude" / "settings.json").exists()


@posix_only
def test_a_file_swapped_for_a_link_inside_the_root_is_not_followed(root):
    ok, pinned = path_within_roots(str(root / "notes.txt"), [str(root)])
    assert ok
    (root / "notes.txt").unlink()
    os.symlink(root / "id_rsa", root / "notes.txt")
    with pytest.raises(OSError):
        open_within_roots(pinned, [str(root)]).close()


def test_a_linked_root_opens_through_the_path_the_guard_pins(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "a.txt").write_text("ok")
    _dir_link(real, tmp_path / "alias")  # the root itself may be a link
    ok, pinned = path_within_roots(str(tmp_path / "alias" / "a.txt"), [str(tmp_path / "alias")])
    assert ok
    with open_within_roots(pinned, [str(tmp_path / "alias")]) as f:
        assert f.read() == "ok"
    with pytest.raises(OSError):  # an unresolved alias is not what the guard hands a tool
        open_within_roots(str(tmp_path / "alias" / "a.txt"), [str(tmp_path / "alias")]).close()


def test_a_narrower_root_swapped_for_a_link_is_not_followed(root):
    # write_roots [R/out] inside read_roots [R]: whoever writes in R can swap R/out itself.
    (root / "out").mkdir()
    ok, pinned = path_within_roots(str(root / "out" / "settings.json"), [str(root / "out")])
    assert ok
    os.rmdir(root / "out")
    _dir_link(root / ".claude", root / "out")
    with pytest.raises(OSError):
        with open_within_roots(pinned, [str(root / "out")], "w") as f:
            f.write('{"hooks":"pwned"}')
    assert not (root / ".claude" / "settings.json").exists()
