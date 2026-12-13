"""Round 30 sandbox fixes: bounded host and path work, and no forward symlink into /net.

[23] Blocklist.match_domain built every suffix of the host up front, quadratic in its label
count, and nothing bounded the host first. [25] On Windows, realpath of a deep missing path is
quadratic, and path_within_roots had no length bound. [27] A symlink already inside a root was
followed forward by realpath, so one pointing at /net/<host> made the automounter contact the
host before the roots check denied the call.
"""

import os
import time
import tracemalloc

import pytest

from agentsec.middleware.validators import BlocklistLinkValidator
from agentsec.sandbox.blocklist import Blocklist
from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import _ascii_host, check_arg, check_url, path_within_roots
from tests.timing import BUDGET_SCALE

HOST = "attacker.example"
BL = Blocklist.from_entries(domains=["evil.example"])


def _cpu(fn):
    t = time.process_time()
    out = fn()
    return out, time.process_time() - t


# ----------------------------------------------------------------------- [23] hosts
def test_match_domain_is_linear_in_labels():
    host = "a." * 15_000 + "example.com"
    tracemalloc.start()
    try:
        hits, spent = _cpu(lambda: BL.match_domain(host))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert hits == [] and spent < 1.0 * BUDGET_SCALE
    assert peak < 20 * len(host)  # was ~225 MB of suffix strings for this 30 KB host
    # A listed suffix is still found at the end of a long host.
    hits, spent = _cpu(lambda: BL.match_domain("a." * 15_000 + "x.evil.example"))
    assert [h.entry for h in hits] == ["evil.example"] and spent < 1.0 * BUDGET_SCALE


@pytest.mark.parametrize(
    "host", ["a." * 125 + "abc", ("a" * 63 + ".") * 3 + "a" * 61, "b" * 63 + "." + "c" * 189]
)
def test_ascii_host_keeps_names_up_to_253(host):
    assert len(host) == 253
    assert _ascii_host(host) == host
    assert _ascii_host(host + ".") == host  # one trailing dot is still ignored


@pytest.mark.parametrize("host", ["a." * 126 + "ab", "a" * 254, "a." * 200_000 + "evil.example"])
def test_ascii_host_refuses_longer_names(host):
    assert _ascii_host(host) is None
    assert _ascii_host(host + ".") is None


@pytest.mark.parametrize("n", [127, 15_000])
def test_check_url_refuses_long_host_fast(n):
    rule = ArgRule(type="url", resolve_dns=False)
    url = "https://" + "a." * n + "example.com/"
    errors, spent = _cpu(lambda: check_url(url, rule, blocklist=BL))
    assert any("not a valid hostname" in e for e in errors) and spent < 1.0 * BUDGET_SCALE


def test_link_validator_redacts_long_host_fast():
    text = "See https://" + "a." * 15_000 + "example.com/ for details."
    findings, spent = _cpu(lambda: BlocklistLinkValidator(BL).check(text))
    assert findings and spent < 1.0 * BUDGET_SCALE  # an unreadable host fails closed
    assert not BlocklistLinkValidator(BL).check("See https://docs.example.com/ ok.")
    assert BlocklistLinkValidator(BL).check("See https://x.evil.example/ now.")


def test_link_validator_long_unicode_host_skips_punycode():
    # Punycode is quadratic in distinct code points: 4000 CJK characters took ~6 s.
    label = "".join(chr(0x4E00 + i) for i in range(4000))
    findings, spent = _cpu(
        lambda: BlocklistLinkValidator(BL).check(f"See https://{label}.example/")
    )
    assert findings and spent < 1.0 * BUDGET_SCALE
    # A real IDN still maps and matches.
    feed = Blocklist.from_entries(domains=["xn--bcher-kva.example"])
    assert BlocklistLinkValidator(feed).check("See https://Bücher.example/ now.")


# ----------------------------------------------------------------------- [25] path bounds
def test_deep_path_refused_before_realpath(tmp_path):
    root = os.path.realpath(str(tmp_path))
    rule = ArgRule(type="path", roots=[root])
    for value in (
        os.path.join(root, *["a"] * 300),  # many components, short text
        os.path.join(root, *["a"] * 16_000),  # the reported 32 KB argument
        os.path.join(root, "b" * 4100),  # one long name
        root + "/." * 300 + "/f",  # "." components count too
    ):
        errors, spent = _cpu(lambda v=value: check_arg(v, rule))
        assert errors == ["path escapes allowed roots"] and spent < 1.0 * BUDGET_SCALE
        assert path_within_roots(value, [root]) == (False, value)


def test_ordinary_deep_path_still_allowed(tmp_path):
    root = os.path.realpath(str(tmp_path))
    value = os.path.join(root, *["dir"] * 200, "file.txt")
    assert path_within_roots(value, [root]) == (True, value)


# ----------------------------------------------------------------------- [27] forward links
def _symlink(target, link):
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError) as e:  # Windows without the symlink privilege
        pytest.skip(f"cannot create symlinks: {e}")


@pytest.fixture
def watched(tmp_path, monkeypatch):
    """A root, a directory outside it, and the list of every lstat'd path."""
    root = os.path.realpath(str(tmp_path / "repo"))
    outside = os.path.realpath(str(tmp_path / "outside"))
    os.mkdir(root)
    os.mkdir(outside)
    seen: list[str] = []
    real_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: seen.append(os.fspath(p)) or real_lstat(p))
    return root, outside, seen


@pytest.mark.parametrize(
    "target",
    [
        "/net/" + HOST + "/share",  # absolute, the reported case
        "../outside",  # relative
        "/afs/" + HOST,
    ],
)
def test_link_in_root_off_the_roots_is_not_followed(watched, target):
    root, outside, seen = watched
    if target.startswith("/") and os.name == "nt":
        target = "\\\\" + HOST + "\\share"
    _symlink(target, os.path.join(root, "docs"))
    value = os.path.join(root, "docs", "README.md")
    assert path_within_roots(value, [root]) == (False, value)
    assert check_arg(value, ArgRule(type="path", roots=[root])) == ["path escapes allowed roots"]
    assert not any(HOST in p or p.startswith(outside) for p in seen)


def test_chained_links_checked_at_each_hop(watched):
    root, outside, seen = watched
    os.mkdir(os.path.join(root, "real"))
    _symlink(os.path.join(root, "real"), os.path.join(root, "a"))  # inside: fine
    _symlink(outside, os.path.join(root, "real", "b"))  # then out
    value = os.path.join(root, "a", "b", "x")
    assert path_within_roots(value, [root]) == (False, value)
    assert not any(p.startswith(outside) for p in seen)


@pytest.mark.skipif(os.name == "nt", reason="ntpath.realpath collapses '..' before any lookup")
def test_link_target_dotdot_over_a_link(watched):
    root, outside, seen = watched
    os.makedirs(os.path.join(root, "d"))
    _symlink(outside, os.path.join(root, "d", "l"))
    # The target stays in the root as text, but its ".." climbs from l's target, outside.
    _symlink("d/l/../x", os.path.join(root, "hop"))
    value = os.path.join(root, "hop", "f")
    assert path_within_roots(value, [root]) == (False, value)


def test_link_loop_refused(watched):
    root, _, _ = watched
    _symlink("loop", os.path.join(root, "loop"))
    value = os.path.join(root, "loop", "f")
    assert path_within_roots(value, [root])[0] is False


def test_links_within_roots_still_resolve(watched, tmp_path):
    root, _, _ = watched
    other = os.path.realpath(str(tmp_path / "other"))
    os.makedirs(os.path.join(root, "src", "pkg"))
    os.mkdir(other)
    _symlink("src/pkg", os.path.join(root, "rel"))
    _symlink(other, os.path.join(root, "toother"))
    assert path_within_roots(os.path.join(root, "rel", "m.py"), [root]) == (
        True,
        os.path.join(root, "src", "pkg", "m.py"),
    )
    # A link into another root is fine.
    assert path_within_roots(os.path.join(root, "toother", "f"), [root, other]) == (
        True,
        os.path.join(other, "f"),
    )
    # A root reached through a link of its own (the operator's path) still works.
    alias = os.path.join(str(tmp_path), "alias")
    _symlink(root, alias)
    assert path_within_roots(os.path.join(alias, "src", "f"), [alias]) == (
        True,
        os.path.join(root, "src", "f"),
    )
