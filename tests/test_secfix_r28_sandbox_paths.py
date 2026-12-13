"""A path argument's `pattern` and `enum` must hold for the path the tool is handed.

check_arg applied them to the raw text only, while _pin_paths hands the tool the resolved path,
so a symlink (or "..") below a root with an allowed name reached a file the allowlist excludes.
"""

from __future__ import annotations

import os

import pytest

from agentsec.sandbox import Policy, ToolDenied, ToolGuard
from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import check_arg
from agentsec.types import ToolCall


def _symlink(target, link, **kw) -> None:
    try:
        os.symlink(target, link, **kw)
    except (OSError, NotImplementedError) as exc:  # Windows without developer mode
        pytest.skip(f"cannot create symlinks here: {exc}")


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    (r / "docs").mkdir(parents=True)
    (r / "README.md").write_text("docs")
    (r / "internal.cfg").write_text("SECRET")
    (r / "docs" / "guide.md").write_text("guide")
    (r / "private.md").write_text("SECRET")
    return r


def _guard(root) -> ToolGuard:
    r = str(root)
    return ToolGuard(
        Policy.from_dict(
            {
                "tools": {
                    "read_doc": {"args": {"path": {"type": "path", "roots": [r],
                                                   "pattern": r".*\.md"}}},
                    "open_doc": {"args": {"path": {"type": "path", "roots": [r], "enum": [
                        os.path.join(r, "README.md"), os.path.join(r, "notes.md")]}}},
                    "read_sub": {"args": {"path": {"type": "path", "roots": [r],
                                                   "pattern": ".*[\\\\/]docs[\\\\/].*"}}},
                }
            }
        )
    )  # fmt: skip


def _read(path):
    with open(path) as f:
        return f.read()


@pytest.mark.parametrize("tool", ["read_doc", "open_doc"])
def test_symlink_with_allowed_name_to_excluded_file_is_denied(root, tool):
    _symlink(root / "internal.cfg", root / "notes.md")
    with pytest.raises(ToolDenied):
        _guard(root).execute(ToolCall(tool, {"path": str(root / "notes.md")}), _read)


def test_symlinked_directory_below_root_is_denied(root):
    (root / "conf").mkdir()
    (root / "conf" / "x.md").write_text("SECRET")
    _symlink(root / "conf", root / "docs2", target_is_directory=True)
    rule = ArgRule(type="path", roots=[str(root)], pattern=r".*[\\/]docs2[\\/].*\.md")
    assert check_arg(str(root / "docs2" / "x.md"), rule)


@pytest.mark.skipif(os.name != "nt", reason="junctions are Windows only")
def test_junction_below_root_is_denied(root):
    import _winapi

    (root / "conf").mkdir()
    (root / "conf" / "x.md").write_text("SECRET")
    _winapi.CreateJunction(str(root / "conf"), str(root / "docs" / "j"))  # no privilege needed
    with pytest.raises(ToolDenied):  # matches docs[\\/].*, but the tool would get conf\x.md
        _guard(root).execute(
            ToolCall("read_sub", {"path": str(root / "docs" / "j" / "x.md")}), _read
        )


@pytest.mark.parametrize(
    "suffix",
    [
        os.path.join("docs", "..", "private.md"),  # ".." leaves the subfolder the pattern names
        os.path.join("docs", ".", "guide.md"),
        "docs" + os.sep + os.sep + "guide.md",
    ],
)
def test_dot_components_below_root_are_denied_when_pattern_is_set(root, suffix):
    with pytest.raises(ToolDenied):
        _guard(root).execute(ToolCall("read_sub", {"path": str(root) + os.sep + suffix}), _read)


def test_benign_paths_still_pass(root):
    g = _guard(root)
    assert g.execute(ToolCall("read_doc", {"path": str(root / "README.md")}), _read) == "docs"
    assert g.execute(ToolCall("open_doc", {"path": str(root / "README.md")}), _read) == "docs"
    sub = str(root / "docs" / "guide.md")
    assert g.execute(ToolCall("read_sub", {"path": sub}), _read) == "guide"
    # Forward slashes on Windows are the same path.
    assert g.execute(ToolCall("read_doc", {"path": sub.replace("\\", "/")}), _read) == "guide"


def test_root_given_through_a_symlink_still_passes(root, tmp_path):
    # The policy owns its root's own path (macOS /tmp -> /private/tmp is the common case).
    link = tmp_path / "rootlink"
    _symlink(root, link, target_is_directory=True)
    rule = ArgRule(type="path", roots=[str(link)], pattern=r".*\.md")
    assert check_arg(str(link / "README.md"), rule) == []
    assert check_arg(os.path.join(os.path.realpath(root), "README.md"), rule) == []


def test_rule_without_pattern_or_enum_is_unchanged(root):
    _symlink(root / "README.md", root / "alias.md")
    assert check_arg(str(root / "alias.md"), ArgRule(type="path", roots=[str(root)])) == []
